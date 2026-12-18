"""The writer that test_w4c2_ready_group_commit.py kills. Not a test module: it is run as a child process.

    python -m recursion_core.events.tests.w4c2_crash_child <path> <threads> <stop after> <seed>

<threads> threads each call ``commit_ready`` with one Stop record at a time, and print ``acked <seq>`` only after
the call returned. When <stop after> acks were printed, the thread that printed the last one ends the process at
once with ``os._exit(9)``, wherever the other threads are (in a group's inserts, in its COMMIT, or waiting).
A writer that raises ends the process with ``os._exit(3)`` after printing the traceback.
"""

from __future__ import annotations

import os
import random
import sys
import threading
import traceback

from recursion_core.events.db import EventStore
from recursion_core.events.tests import sqlite_wal_stub

LOG = 'run:w4c2-crash'


def main(argv: list[str]) -> int:
    sqlite_wal_stub.setUpModule()
    path, threads, stop_after, seed = argv[0], int(argv[1]), int(argv[2]), int(argv[3])
    store = EventStore(path)
    printed, lock = [0], threading.Lock()

    def writer(index: int) -> None:
        try:
            write(index)
        except BaseException:                  # noqa: BLE001 - a writer that cannot go on ends the process
            traceback.print_exc()
            os._exit(3)

    def write(index: int) -> None:
        rng = random.Random(seed * 100 + index)
        while True:
            note = 'x' * rng.randrange(0, 3000)          # a group spans one or several WAL frames
            seqs = store.commit_ready([{'session_id': LOG, 'run_id': 'crash', 'turn_id': None,
                                        'type': 'stop.requested', 'source': 'core', 'trust': 'trusted',
                                        'payload': {'thread': index, 'note': note}}])
            with lock:
                for seq in seqs:
                    sys.stdout.write(f'acked {seq}\n')
                sys.stdout.flush()
                printed[0] += len(seqs)
                if printed[0] >= stop_after:
                    os._exit(9)

    for index in range(threads):
        threading.Thread(target=writer, args=(index,), daemon=True).start()
    threading.Event().wait()
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
