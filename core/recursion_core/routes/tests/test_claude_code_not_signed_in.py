"""An engine that is not signed in is said to be not signed in, by the recorded fixture's own fields.

The fixture ``routes/engines/fixtures/claude_code/captured-2.1.326-not-signed-in.jsonl`` is one real run of Claude
Code 2.1.326 on a host where the engine was not signed in (figures and identifiers stand-ins, shape exact). Fed to
the route's own reader it is ``auth_failed`` with words that name the one thing to do; another error stays
``engine_error``; a successful run is unchanged. Fakes only: no real ``claude``, no credential, no network.
"""

import copy
import re
import unittest
from unittest.mock import patch

from recursion_core.routes import claude_code as cc
from recursion_core.routes import contract as c
from recursion_core.routes.tests.fakes import claude_error, claude_ok
from recursion_core.routes.tests.test_usage_claude_code_recorded import recorded_lines, run
from recursion_core.routes.tests.test_usage_codex import token_events

on_any_host = patch("recursion_core.routes.base.platform_supported", lambda: True, create=True)


def changed(change) -> list:
    lines = copy.deepcopy(recorded_lines())
    change(lines)
    return lines


class FixturePinTest(unittest.TestCase):
    def test_the_fields_read_are_the_recorded_fixture_s(self):
        system, assistant, result = recorded_lines()
        self.assertEqual(assistant["type"], "assistant")
        self.assertEqual(assistant["error"], cc.NOT_SIGNED_IN_ERROR)
        self.assertIs(assistant["is_api_error_message"], True)
        self.assertIs(result["is_error"], True)
        self.assertNotIn("error", result)            # the result itself names no error
        self.assertIsNone(result["api_error_status"])
        asked = set()

        class Recording(dict):
            def get(self, key, default=None):
                asked.add(key)
                return super().get(key, default)

        self.assertTrue(cc._not_signed_in(Recording(assistant)))
        self.assertEqual(asked, {"error", "is_api_error_message"})
        self.assertLessEqual(asked, set(assistant))

    def test_the_words_name_the_one_thing_to_do_and_show_no_address_or_code(self):
        words = cc.NOT_SIGNED_IN
        self.assertIn("not signed in", words)
        self.assertIn("Sign in to Claude Code yourself", words)
        for bad in ("http", "://", "www.", "/login", "@"):
            self.assertNotIn(bad, words)
        self.assertIsNone(re.search(r"\d", words))
        self.assertTrue(words.isascii())


@on_any_host
class NotSignedInTest(unittest.TestCase):
    def test_the_recorded_run_is_said_to_be_not_signed_in(self):
        res = run(recorded_lines())
        self.assertEqual(res["status"], "error")
        self.assertEqual(res["code"], c.AUTH_FAILED)
        self.assertEqual(res["detail"], cc.NOT_SIGNED_IN)
        self.assertEqual(len(token_events(res)), 1)   # its usage event is still the run's last

    def test_another_error_stays_engine_error(self):
        def other_error(lines):
            lines[1]["error"] = "x-another-error"

        def not_api_error(lines):
            lines[1]["is_api_error_message"] = False

        def no_assistant(lines):
            del lines[1]

        for name, script in (("stand-in error", claude_error()), ("another error value", changed(other_error)),
                             ("not an api error message", changed(not_api_error)),
                             ("no assistant envelope", changed(no_assistant))):
            with self.subTest(name):
                res = run(script)
                self.assertEqual(res["code"], c.ENGINE_ERROR)
                self.assertNotEqual(res["detail"], cc.NOT_SIGNED_IN)

    def test_on_another_route_the_result_is_as_before(self):
        res = run(recorded_lines(), kind="api_key", conn_id="key-1", credential_env="ANTHROPIC_API_KEY")
        self.assertEqual(res["code"], c.ENGINE_ERROR)
        self.assertEqual(res["detail"], "success")

    def test_a_successful_run_is_unchanged(self):
        def success(lines):
            lines[2]["is_error"] = False

        res = run(changed(success))
        self.assertEqual((res["status"], res["code"]), (c.OK, None))
        self.assertEqual(res["text"], recorded_lines()[2]["result"])
        ok = run(claude_ok())
        self.assertEqual((ok["status"], ok["code"], ok["text"]), (c.OK, None, "answer"))


if __name__ == "__main__":
    unittest.main()
