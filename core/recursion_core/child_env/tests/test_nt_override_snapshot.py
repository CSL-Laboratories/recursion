import ntpath
import unittest
from concurrent.futures import ThreadPoolExecutor
from unittest.mock import patch

from recursion_core.child_env import policy


class OverrideSnapshot(unittest.TestCase):
    def test_one_generation(self):
        values = {"Temp": "one", "Tmp": "one"}
        original = policy._DENIED

        def search(name):
            if name == "Temp":
                pool.submit(values.update, Temp="two", Tmp="two").result(timeout=5)
            return original.search(name)

        with ThreadPoolExecutor(1) as pool, patch.object(policy, "os") as system, \
                patch.object(policy, "_nt_home_ok", return_value=True), patch.object(policy, "_DENIED") as pattern:
            system.name, system.path = "nt", ntpath
            pattern.search.side_effect = search
            child = policy.build_child_env("codex", home="state", auth_mode="subscription",
                                           parent={}, overrides=values)
        self.assertEqual((child["TEMP"], child["TMP"]), ("one", "one"))
        self.assertEqual(values["Tmp"], "two")


if __name__ == "__main__":
    unittest.main()
