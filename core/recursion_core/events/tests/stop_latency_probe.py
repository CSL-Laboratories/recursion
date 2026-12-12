"""Time Stop writes on this host. Not a test module (``unittest discover`` does not collect it): it informs, it
never gates, and a hosted runner's disk is not SLA evidence.

    python -m recursion_core.events.tests.stop_latency_probe [--rounds N]

Prints one JSON object: the store's ``sqlite_identity`` and, for each case, p50, p95 and p99 (nearest rank, in
milliseconds) of

    S2  one ``commit_ready`` call (one COMMIT)
    S3  64 Stops released together, one transaction(priority='stop') each: p95 over the 64
    S4  64 Stops released together through ``commit_ready`` (groups of up to 8)
    S5  a Stop that arrives while a 'log' transaction is open for about 2 ms: wait plus commit

It uses ``EventStore`` (``synchronous=FULL``) where the real store runs, and says when it fell back to ``FakeStore``
(``synchronous=OFF``, no durability: not a latency of a Stop). Exit status 0 always.
"""

from __future__ import annotations

import json
import math
import os
import shutil
import sys
import tempfile
import threading
import time

from recursion_core.events import db as D


def event(i: int) -> dict:
    return {'session_id': 'run:probe', 'run_id': 'probe', 'turn_id': None, 'type': 'stop.requested',
            'source': 'core', 'trust': 'trusted', 'payload': {'i': i}}


def ranks(samples: list) -> dict:
    ordered = sorted(samples)

    def at(p: float) -> float:
        return round(ordered[max(1, math.ceil(p * len(ordered))) - 1] * 1000.0, 3)
    return {'n': len(ordered), 'p50': at(0.50), 'p95': at(0.95), 'p99': at(0.99)}


def burst(store, write) -> list:
    barrier, times, lock = threading.Barrier(64), [], threading.Lock()

    def run(i: int) -> None:
        barrier.wait()
        start = time.perf_counter()
        write(i)
        took = time.perf_counter() - start
        with lock:
            times.append(took)
    threads = [threading.Thread(target=run, args=(i,)) for i in range(64)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    return times


def main(argv: list[str]) -> int:
    rounds = int(argv[argv.index('--rounds') + 1]) if '--rounds' in argv else 5
    folder = tempfile.mkdtemp(prefix='stop-latency-')
    try:
        if D.fcntl is not None:
            store, kind = D.EventStore(os.path.join(folder, 'events.sqlite3')), 'EventStore (synchronous=FULL)'
        else:
            store, kind = D.FakeStore(), 'FakeStore (synchronous=OFF): not a latency of a durable Stop'
        out = {'store': kind, 'sqlite_identity': list(store.sqlite_identity), 'python': sys.version.split()[0],
               'gil_enabled': getattr(sys, '_is_gil_enabled', lambda: True)(), 'informing': 'not SLA evidence'}
        s2 = []
        for i in range(64 * rounds):
            start = time.perf_counter()
            store.commit_ready([event(i)])
            s2.append(time.perf_counter() - start)
        out['S2_single_commit_ready'] = ranks(s2)

        def one_transaction(i: int) -> None:
            with store.transaction(priority='stop') as tx:
                tx.append(event(i))
        out['S3_burst_64_one_commit_each'] = ranks([t for _ in range(rounds) for t in burst(store, one_transaction)])
        out['S4_burst_64_ready_groups'] = ranks([t for _ in range(rounds)
                                                 for t in burst(store, lambda i: store.commit_ready([event(i)]))])
        s5 = []
        for i in range(16 * rounds):
            opened, done = threading.Event(), threading.Event()

            def log_writer() -> None:
                with store.transaction(priority='log') as tx:
                    tx.append(event(-i))
                    opened.set()
                    done.wait(0.002)
            writer = threading.Thread(target=log_writer)
            writer.start()
            opened.wait()
            start = time.perf_counter()
            store.commit_ready([event(i)])
            s5.append(time.perf_counter() - start)
            writer.join()
        out['S5_stop_behind_open_log_transaction'] = ranks(s5)
        store.close()
        print(json.dumps(out, sort_keys=True))
    except Exception as exc:                # noqa: BLE001 - a probe reports and exits 0
        print(json.dumps({'error': f'{type(exc).__name__}: {exc}'}))
    finally:
        shutil.rmtree(folder, True)
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
