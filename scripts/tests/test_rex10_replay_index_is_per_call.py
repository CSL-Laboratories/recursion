"""Rex-10 NF-2: the replay index belongs to the reduce call that builds it.

``kernel.reduce`` kept its lookup index in the module global ``_INDEX`` while it ran, and ``_record``,
``_state_for``, ``_set_object_state`` and ``_insert_record`` read that global. A lookup on another thread (an admit,
a packet derivation, or another reduce) during a running reduce read the running call's index instead of its own
state. The index is now an argument of each helper, passed only inside ``reduce``.

The stream is the ``tools/perf_bench.py`` replay (24 owner intents); its final digest below was computed on master
``3711c5f2`` with Python 3.12 and free-threaded 3.14 and agrees on both.
"""

from __future__ import annotations

import importlib.util
import json
import sys
import threading
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
FIXTURES = ROOT / "scripts" / "tests" / "v3" / "planning" / "fixtures"
REPLAY_DIGEST = "05cfbe8804618b3d7a3f64ca8ac257d8e98313613635ed13b5e461e186702a08"


def _stream():
    """(kernel module, genesis, events) from the perf bench, imported from this tree."""
    spec = importlib.util.spec_from_file_location("rex10_perf_bench_replay", ROOT / "tools" / "perf_bench.py")
    bench = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(bench)
    product = bench.load_product(ROOT)  # imports the planning kernel from ROOT afresh
    kernel = sys.modules["scripts.v3.planning.replay.kernel"]
    genesis, events = bench._replay_stream(product)
    return kernel, genesis, events


def _replay(kernel, genesis, events) -> dict:
    state = genesis
    for event in events:
        state = kernel.reduce(state, event)
    return state


class ReplayIndexTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.kernel, cls.genesis, cls.events = _stream()

    def test_a_lookup_outside_a_running_reduce_reads_its_own_state(self) -> None:
        kernel, genesis, events = self.kernel, self.genesis, self.events
        state_b = kernel.reduce(kernel.reduce(genesis, events[0]), events[1])
        wanted = events[1]["primary_record"]
        stored = next(r for r in state_b["records"] if r["id"] == wanted["id"] and r["version"] == wanted["version"])
        ref_b = kernel.object_ref(stored)
        entered, release = threading.Event(), threading.Event()
        real_insert = kernel._insert_record

        def paused_insert(*args, **kwargs):
            entered.set()
            release.wait(5)
            return real_insert(*args, **kwargs)

        failures: list = []

        def run_reduce() -> None:
            try:
                kernel.reduce(genesis, events[0])
            except BaseException as exc:  # reported on the main thread
                failures.append(exc)

        with mock.patch.object(kernel, "_insert_record", paused_insert):
            worker = threading.Thread(target=run_reduce)
            worker.start()
            try:
                self.assertTrue(entered.wait(5), "the reduce never reached its first insert")
                found = kernel._record(state_b, ref_b)
            finally:
                release.set()
                worker.join(10)
        self.assertFalse(worker.is_alive())
        self.assertEqual(failures, [])
        self.assertIs(found, stored)

    def test_the_replay_digest_is_unchanged(self) -> None:
        state = _replay(self.kernel, self.genesis, self.events)
        self.assertEqual(len(self.events), 24)
        self.assertEqual(state["content_digest"], REPLAY_DIGEST)

    def test_the_kernel_has_no_module_index(self) -> None:
        self.assertFalse(hasattr(self.kernel, "_INDEX"))

    def test_every_helper_call_inside_reduce_is_given_the_index(self) -> None:
        # Every frozen M1A fixture's commands are admitted (each admit reduces its events). A helper called inside
        # reduce without the index still gives the right answer by scanning the whole projection, only slower, so
        # this spy is what pins each of the call sites.
        kernel = self.kernel
        inside = threading.local()
        missing: list = []
        seen: dict = {}
        real_reduce = kernel.reduce

        def spying_reduce(*args, **kwargs):
            inside.depth = getattr(inside, "depth", 0) + 1
            try:
                return real_reduce(*args, **kwargs)
            finally:
                inside.depth -= 1

        def spy(name, real):
            def wrapper(*args, index=None, **kwargs):
                if getattr(inside, "depth", 0):
                    seen[name] = seen.get(name, 0) + 1
                    if index is None:
                        missing.append(name)
                return real(*args, index=index, **kwargs)
            return wrapper

        names = ("_record", "_set_object_state", "_set_ref_state", "_insert_record")
        cases = [case for path in sorted(FIXTURES.glob("F-M1A-*.json"))
                 for case in json.loads(path.read_text(encoding="utf-8"))["cases"]]
        self.assertTrue(cases)
        with mock.patch.object(kernel, "reduce", spying_reduce), \
                mock.patch.multiple(kernel, **{name: spy(name, getattr(kernel, name)) for name in names}):
            for case in cases:
                state, journal = kernel.genesis(case["genesis"]), []
                for command in [*case["initial_commands"], *case["commands"]]:
                    state, _events, _receipt, journal = kernel.admit(
                        state, state["content_digest"], command, case["authority_fixtures"],
                        case["policy_fixtures"], journal)
        self.assertEqual(sorted(seen), sorted(names))
        self.assertEqual(missing, [])

    def test_replays_on_many_threads_at_once_all_reach_the_same_digest(self) -> None:
        # Free-threaded 3.14 (GIL off) runs these reduces truly at once; each must use only its own index.
        threads, rounds = 8, 3
        barrier = threading.Barrier(threads, timeout=30)
        results: list = []
        lock = threading.Lock()

        def worker() -> None:
            try:
                barrier.wait()
                digests = [_replay(self.kernel, self.genesis, self.events)["content_digest"] for _ in range(rounds)]
            except BaseException as exc:  # reported on the main thread
                digests = [repr(exc)]
            with lock:
                results.extend(digests)

        pool = [threading.Thread(target=worker) for _ in range(threads)]
        for thread in pool:
            thread.start()
        for thread in pool:
            thread.join(120)
        self.assertFalse(any(thread.is_alive() for thread in pool))
        self.assertEqual(results, [REPLAY_DIGEST] * (threads * rounds))


if __name__ == "__main__":
    unittest.main()
