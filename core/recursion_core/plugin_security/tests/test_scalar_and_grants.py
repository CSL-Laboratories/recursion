import importlib
import json
import unittest
from unittest.mock import patch

from recursion_core.plugin_security import Refused, ReservedEffects, canonical, destinations


class Text(str):
    pass


class ScalarAndGrantTests(unittest.TestCase):
    def test_ascii(self):
        module = importlib.import_module(canonical.__module__)
        for value in ("", "run-42", "".join(map(chr, range(128)))):
            expected = json.dumps(value, ensure_ascii=True).encode("ascii")
            with patch.object(module, "json", wraps=json) as encoder:
                self.assertEqual(canonical(value), expected)
                encoder.dumps.assert_not_called()
        for value, detail in ((Text("abc"), "Text"), ("\u2603", "non-ASCII text")):
            with self.assertRaises(Refused) as cm:
                canonical(value)
            self.assertEqual((cm.exception.code, cm.exception.detail), ("noncanonical_value", detail))

    def test_grants(self):
        def check(grants):
            return destinations.check_destination("api.example.org", grants, ReservedEffects(), ["93.184.216.34"])

        first = "api.example.org:443"
        with patch.object(destinations, "_split", wraps=destinations._split) as split:
            self.assertEqual(check(iter([first, "b.example.org"])), "93.184.216.34")
            self.assertEqual(split.call_count, 2)
        with self.assertRaisesRegex(TypeError, "^granted and addresses are lists of strings$"):
            check([first, Text("b.example.org")])
        with self.assertRaises(Refused) as cm:
            check(["api.example.org:80"])
        self.assertEqual(cm.exception.code, "destination_not_granted")


if __name__ == "__main__":
    unittest.main()
