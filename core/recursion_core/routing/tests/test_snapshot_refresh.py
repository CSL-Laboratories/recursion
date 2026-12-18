import unittest
from concurrent.futures import ThreadPoolExecutor

from recursion_core.routing import router


class SnapshotTests(unittest.TestCase):
    def test_refresh_during_snapshot(self):
        class Entry(dict):
            def get(self, key, default=None):
                if key == "routable":
                    pool.submit(engines.update, pi={"routable": True}).result()
                return super().get(key, default)

        engines = {"codex": Entry(routable=True)}
        with ThreadPoolExecutor(1) as pool:
            data, error = router.snapshot({"engines": engines})
        self.assertIsNone(error)
        self.assertEqual(data, {"codex": {"routable": True, "reason": None}})
        self.assertIn("pi", engines)
