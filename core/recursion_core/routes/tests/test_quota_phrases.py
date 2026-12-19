import unittest

from recursion_core.routes.contract import sounds_like_quota


class QuotaTextTests(unittest.TestCase):
    def test_message(self):
        self.assertTrue(sounds_like_quota("\u0130: Too Many Requests"))
        self.assertTrue(sounds_like_quota("RATE-LIMIT"))
        for value in ("rate_limit", "rate\u00a0limit", b"quota", None):
            self.assertFalse(sounds_like_quota(value))

    def test_custom_text(self):
        class Message(str):
            calls = 0

            def lower(self):
                self.calls += 1
                return "rate limit" if self.calls == 2 else ""

        self.assertTrue(sounds_like_quota(Message()))
