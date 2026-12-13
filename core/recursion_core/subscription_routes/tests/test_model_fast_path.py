import unittest
from unittest.mock import patch

from recursion_core.subscription_routes import own_loop as route


class ModelTests(unittest.TestCase):
    def test_model_characters_and_length(self):
        self.assertEqual(route._model("nous", None), "")
        for code in range(256):
            value = "ab" + chr(code)
            if 33 <= code <= 126:
                self.assertIs(route._model("nous", value), value)
            else:
                self.assert_malformed(value)
        for value in ("", "x" * 129, "\u2603", 3):
            self.assert_malformed(value)

    def assert_malformed(self, value):
        with self.assertRaises(route.OwnLoopRouteRefused) as cm:
            route._model("nous", value)
        self.assertEqual(cm.exception.args, ("nous: model_malformed",))

    def test_subclass_iteration(self):
        class Model(str):
            def __iter__(self):
                return iter(" ")

        self.assert_malformed(Model("valid"))

    def test_plain_model_avoids_character_loop(self):
        value = "x" * 128
        with patch.object(route, "ord", create=True, wraps=ord) as check:
            self.assertIs(route._model("nous", value), value)
            check.assert_not_called()


if __name__ == "__main__":
    unittest.main()
