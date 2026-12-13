import unittest
from unittest.mock import patch

from recursion_core.child_env import policy


class EntryTests(unittest.TestCase):
    def test_entries(self):
        for value, expected in (("", [""]), (" , A,\tB ,", ["", "a", "b", ""]),
                                ("HTTP://A,b", ["a", "b"]), ("a\u2003b", ["a", "b"]),
                                ("\u0130,X", ["i\u0307", "x"])):
            self.assertEqual(policy._no_proxy_entries(value), expected)

    def test_patterns(self):
        for pattern in ("", "abc", "*", "*.abc", "ab*bc", "a**c", "a*\nc"):
            for text in ("", "abc", "abbc", "x.abc", "a\nc", "a\n\nc"):
                p, t = pattern.split("\n"), text.split("\n")
                expected = len(p) == len(t) and all(map(policy._star_match_line, p, t))
                self.assertEqual(policy._star_match(pattern, text), expected)

    def test_addresses(self):
        for entry, expected in (("cache.example", None), ("10.0.0.1", "10.0.0.1"),
                                ("10.1.2.3/8", "10.0.0.0/8"), ("[::1]:80", "::1")):
            parsed = policy._no_proxy_ip(entry)
            self.assertEqual(None if parsed is None else str(parsed), expected)

    def test_subclass_dispatch(self):
        class Text(str):
            def strip(self):
                return "A,B"

            def split(self, sep):
                return ["xyz"]

            def rpartition(self, sep):
                return ("10.0.0.1", "/", "8")

        self.assertEqual(policy._no_proxy_entries(Text("c")), ["a", "b"])
        self.assertTrue(policy._star_match(Text("abc"), "xyz"))
        self.assertEqual(str(policy._no_proxy_ip(Text("cache"))), "10.0.0.0/8")

    def test_work_for_ordinary_names(self):
        with patch.object(policy, "_no_proxy_spans", side_effect=AssertionError):
            self.assertEqual(policy._no_proxy_entries("A,B"), ["a", "b"])
        with patch.object(policy, "_star_match_line", side_effect=AssertionError):
            self.assertTrue(policy._star_match("*.org", "example.org"))
        with patch.object(policy, "ipaddress", wraps=policy.ipaddress) as ip:
            self.assertIsNone(policy._no_proxy_ip("cache.example"))
            ip.ip_address.assert_not_called()


if __name__ == "__main__":
    unittest.main()
