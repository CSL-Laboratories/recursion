"""Code-mode cells under a 16-thread barrier storm: no namespace bleed, GIL still off on 3.14t."""

from __future__ import annotations

import json
import sys
import sysconfig
import threading
import unittest

from recursion_core.gui.codemode import run_cell
from recursion_core.plugin_host.polyglot_abi import HostGrant

THREADS = 16
ROUNDS = 25
GRANT = HostGrant(capabilities=("kv.tag", "kv.rows", "tool.echo"))
WRITER = """
marker = inputs["tag"]
rows = inputs["rows"]
rows[0]["tag"] = marker
total = 0
for r in rows:
    total = total + r["v"] * marker
echoed = call("echo", {"tag": marker})
result = {"tag": marker, "total": total, "echo": echoed["tag"], "first": rows[0]["tag"]}
"""
PROBE = "result = marker"


def free_threaded() -> bool:
    return bool(sysconfig.get_config_var("Py_GIL_DISABLED")) and getattr(sys.flags, "gil", None) == 0


class ThreadStormTests(unittest.TestCase):
    def test_cells_16_threads_no_bleed(self):
        if free_threaded():
            self.assertIs(sys._is_gil_enabled(), False)
        barrier = threading.Barrier(THREADS)
        results = [[] for _ in range(THREADS)]
        errors = []
        shared = [{"v": v, "tag": -1} for v in range(1, 9)]
        tools = {"echo": lambda args: {"tag": args["tag"]}}

        def worker(i):
            try:
                barrier.wait(timeout=30)
                for _ in range(ROUNDS):
                    wrote = run_cell(WRITER, {"tag": i, "rows": shared}, grant=GRANT, tools=tools)
                    probe = run_cell(PROBE, {"tag": i}, grant=GRANT, tools=tools)
                    results[i].append((wrote.refused, wrote.payload, probe.refused, probe.payload))
            except BaseException as error:
                errors.append(repr(error))

        threads = [threading.Thread(target=worker, args=(i,)) for i in range(THREADS)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=120)
        self.assertEqual(errors, [])
        self.assertFalse(any(t.is_alive() for t in threads))
        for i in range(THREADS):
            expected = {"tag": i, "total": 36 * i, "echo": i, "first": i}
            self.assertEqual(len(results[i]), ROUNDS)
            for refused, payload, probe_refused, probe_payload in results[i]:
                self.assertEqual((refused, json.loads(payload)), (None, expected))
                self.assertEqual((probe_refused, probe_payload), ("CELL_ERROR", b""))
        self.assertEqual(shared, [{"v": v, "tag": -1} for v in range(1, 9)])
        if free_threaded():
            self.assertIs(sys._is_gil_enabled(), False)


if __name__ == "__main__":
    unittest.main()
