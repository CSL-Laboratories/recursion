import threading
import unittest

from recursion_core.tui.keymap import Keymap


class BindingTest(unittest.TestCase):
    def test_shared_clients_cannot_both_claim_overlapping_keys(self):
        from concurrent.futures import ThreadPoolExecutor

        snapshots = threading.Barrier(2, timeout=1)

        class Table(dict):
            def copy(self):
                result = super().copy()
                try:
                    snapshots.wait()
                except threading.BrokenBarrierError:
                    pass
                return result

        keys = Keymap(bindings={"runs": Table()})

        def bind(seq):
            return keys.for_client().bind("runs", seq, "runs.next")

        with ThreadPoolExecutor(2) as pool:
            results = list(pool.map(bind, ["v", "v v"]))
        self.assertEqual(results.count(None), 1)
        self.assertEqual(len(keys.bindings["runs"]), 1)
