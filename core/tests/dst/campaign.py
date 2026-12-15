"""The pinned DST campaign: seeds run serially or on worker threads, one ordered corpus digest.

Each seed builds its own root ``SeedStream`` and runs from scratch: no outcome is cached or reused
between seeds, and no generator state is shared between workers. Worker threads share nothing but
the read-only seams' modules; each thread has its own ``FakeStore`` (opening one costs far more than
a run), and every run writes a log of its own in it, so seq starts at 1 for every run and the log
name never enters an outcome.

The corpus digest is SHA-256 over a domain line and then, in seed order, each outcome's canonical
JSON record with its length in front; it is the same for any worker count, run order, platform,
``PYTHONHASHSEED`` and GIL setting. ``CORPUS.sha256`` pins it.

    python -m tests.dst.campaign --seeds 0..1999 --workers 4        (with core/ on PYTHONPATH)
"""

from __future__ import annotations

import argparse
import hashlib
import itertools
import json
import os
import sys
import threading
from concurrent.futures import ThreadPoolExecutor

from recursion_core.events.db import FakeStore

from . import faults, guard
from .faults import FAMILIES
from .ports import thread_clock
from .sim import Recipe, Sim

CORPUS_DOMAIN = b"recursion-dst/corpus/v1\n"
CORPUS_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "CORPUS.sha256")
FULL = range(0, 2000)
SHORT = range(0, 200)


def _stream_for(seed: int):
    return faults.SeedStream(seed)


class StorePool:
    """One live FakeStore per worker thread, each closed with the pool; a fresh log per run."""

    def __init__(self) -> None:
        self._local = threading.local()
        self._lock = threading.Lock()
        self._stores = []
        self._names = itertools.count(1)

    def lease(self):
        store = getattr(self._local, "store", None)
        with self._lock:
            if store is None:
                store = FakeStore(clock=thread_clock)
                self._stores.append(store)
            name = next(self._names)
        self._local.store = store
        return store, "run:dst-%d" % name

    def close(self) -> None:
        with self._lock:
            stores, self._stores = self._stores, []
        for store in stores:
            store.close()
            fin = getattr(store, "_finalizer", None)
            if fin is not None:
                fin()

    def __enter__(self):
        return self

    def __exit__(self, *exc) -> None:
        self.close()

    def run(self, recipe: Recipe):
        """One recipe from scratch on this thread's store."""
        store, log = self.lease()
        return Sim(recipe, store, log, root=_stream_for(recipe.seed)).run()


def run_seed(pool: StorePool, seed: int, families=FAMILIES, defect=None):
    return pool.run(Recipe(seed, tuple(families), defect, None))


def corpus_digest(outcomes) -> str:
    digest = hashlib.sha256(CORPUS_DOMAIN)
    for outcome in sorted(outcomes, key=lambda o: o.seed):
        line = json.dumps(outcome.record(), sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")
        digest.update(b"%d:" % len(line))
        digest.update(line)
    return digest.hexdigest()


class Report:
    def __init__(self, outcomes) -> None:
        self.outcomes = sorted(outcomes, key=lambda o: o.seed)
        self.digest = corpus_digest(self.outcomes)
        self.violations = [o for o in self.outcomes if o.violation is not None]
        self.injected = {f: sum(o.injected[i] for o in self.outcomes) for i, f in enumerate(FAMILIES)}
        self.steps = sum(o.steps for o in self.outcomes)


def run_campaign(seeds, *, workers: int = 1, reverse: bool = False, families=FAMILIES, defect=None) -> Report:
    """Run ``seeds`` (serially when ``workers`` is 1; ``reverse`` runs them last to first)."""
    order = list(seeds)
    if reverse:
        order.reverse()
    with StorePool() as pool, guard.installed():
        if workers == 1:
            outcomes = [run_seed(pool, seed, families, defect) for seed in order]
        else:
            with ThreadPoolExecutor(max_workers=workers, thread_name_prefix="dst") as executor:
                outcomes = list(executor.map(lambda seed: run_seed(pool, seed, families, defect), order))
    return Report(outcomes)


def pinned() -> dict:
    """The pinned digests from ``CORPUS.sha256``: {'0..1999': hex, ...}."""
    out = {}
    with open(CORPUS_FILE, "r", encoding="ascii", newline="") as handle:
        for line in handle.read().split("\n"):
            if not line:
                continue
            digest, label = line.split("  ", 1)
            fields = dict(part.split("=", 1) for part in label.split(" ")[1:])
            out[fields["seeds"]] = digest
    return out


def corpus_text(full: str, short: str) -> str:
    return ("%s  recursion-dst/corpus/v1 seeds=0..1999 families=all defect=none\n"
            "%s  recursion-dst/corpus/v1 seeds=0..199 families=all defect=none\n" % (full, short))


def _seeds(text: str) -> range:
    first, _, last = text.partition("..")
    low, high = int(first), int(last or first)
    if low < 0 or high < low:
        raise argparse.ArgumentTypeError("seeds are LOW..HIGH with 0 <= LOW <= HIGH")
    return range(low, high + 1)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="python -m tests.dst.campaign", description=__doc__.split("\n")[0])
    parser.add_argument("--seeds", type=_seeds, default=FULL, help="LOW..HIGH (default 0..1999)")
    parser.add_argument("--workers", type=int, default=1)
    parser.add_argument("--pin", action="store_true", help="write CORPUS.sha256 (full and short ranges)")
    args = parser.parse_args(argv)
    if args.pin:
        full = run_campaign(FULL, workers=args.workers)
        short = run_campaign(SHORT, workers=args.workers)
        if full.violations or short.violations:
            print("refusing to pin a corpus with violations", file=sys.stderr)
            return 1
        with open(CORPUS_FILE, "w", encoding="ascii", newline="\n") as handle:
            handle.write(corpus_text(full.digest, short.digest))
        print(corpus_text(full.digest, short.digest), end="")
        return 0
    report = run_campaign(args.seeds, workers=args.workers)
    print("seeds=%d..%d workers=%d steps=%d violations=%d digest=%s"
          % (args.seeds.start, args.seeds.stop - 1, args.workers, report.steps, len(report.violations), report.digest))
    print("injected " + " ".join("%s=%d" % (f, n) for f, n in report.injected.items()))
    for outcome in report.violations[:10]:
        print("seed %d: %s at step %d: %s" % (outcome.seed, outcome.violation.code, outcome.violation.step,
                                              outcome.violation.detail))
    return 1 if report.violations else 0


if __name__ == "__main__":
    sys.exit(main())
