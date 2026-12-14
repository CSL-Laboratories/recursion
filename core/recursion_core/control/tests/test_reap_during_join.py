import unittest
from concurrent.futures import ThreadPoolExecutor, wait

from recursion_core.control.registry import InMemoryRunRegistry


class ReapTest(unittest.TestCase):
    def test_join_during_probe(self):
        reg = InMemoryRunRegistry([{"run_id": "r", "members": [{"member_id": "a", "pid": 1}]}])
        with ThreadPoolExecutor(1) as pool:
            def alive(pid):
                join = pool.submit(reg.join_member, "r", 1, "b", 2)
                self.assertIn(join, wait([join], timeout=3).done)
                join.result()
                return False

            self.assertEqual(reg.reap_orphans(alive), [])
        self.assertEqual([m["pid"] for m in reg.get("r")["members"]], [1, 2])
