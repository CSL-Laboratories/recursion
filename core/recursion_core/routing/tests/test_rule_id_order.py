import unittest

from recursion_core.routing.config import ConfigError, load_config


class RuleIdTests(unittest.TestCase):
    def test_error_order(self):
        class Label(str):
            __hash__ = None

        login = {"id": "main", "vendor": "openai", "kind": "api_key",
                 "connection_id": "one", "engines": ["codex"]}
        route = {"engine": "codex"}
        rules = [{"id": str(i), "when": {"tags_all": ["x"]}, "route": route} for i in range(64)]
        raw = {"version": 1, "logins": [login], "default": route, "rules": rules}
        keys = {"one": {"provider": "openai"}}
        for first in ("0", Label("0")):
            rules[0]["id"] = first
            rules[-1]["id"] = "0"
            for last, code in (({}, "bad_route"), (route, "duplicate_rule_id")):
                rules[-1]["route"] = last
                with self.assertRaises(ConfigError) as error:
                    load_config(raw, {}, keys)
                self.assertEqual(error.exception.code, code)
