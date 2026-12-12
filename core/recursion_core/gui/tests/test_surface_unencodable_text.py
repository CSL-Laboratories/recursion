"""Text the daemon sends that UTF-8 cannot encode stays inside the GUI's answer.

``ControlClient`` takes JSON whose strings may hold a lone surrogate (``"\\ud800"`` is valid JSON). Such a
string, shown on a page after HTML escaping, used to raise ``UnicodeEncodeError`` while the page was encoded,
outside the handler's own error answer: the WSGI call raised before ``start_response``, with none of the
page's headers. The page now shows the character as a visible ASCII escape, with the usual status and headers.
"""

from __future__ import annotations

import unittest

from recursion_core.gui.client import ControlClient
from recursion_core.gui.surface import Application


class UnencodableTextTest(unittest.TestCase):
    def answer(self, reply: bytes):
        client = ControlClient(lambda *_: (200, reply))
        app = Application(client, lambda _: True, {"local"}, {"http://local"})
        env = {"REQUEST_METHOD": "GET", "PATH_INFO": "/read", "HTTP_HOST": "local",
               "QUERY_STRING": "command=operator.health.inspect"}
        headers = []
        body = b"".join(app(env, lambda status, fields: headers.append((status, dict(fields)))))
        self.assertEqual(len(headers), 1)
        return headers[0][0], headers[0][1], body

    def test_a_lone_surrogate_is_shown_escaped_with_the_usual_headers(self):
        for reply, shown in ((b'{"status_code":"\\ud800"}', b"\\ud800"),
                             (b'{"status_code":"a\\udfffb"}', b"a\\udfffb")):
            with self.subTest(shown=shown):
                status, fields, body = self.answer(reply)
                self.assertEqual(status, "200 OK")
                self.assertIn(shown, body)
                self.assertEqual(int(fields["Content-Length"]), len(body))
                self.assertIn("Content-Security-Policy", fields)
                self.assertEqual(fields["Content-Type"], "text/html; charset=utf-8")
                body.decode("utf-8")  # the page is valid UTF-8

    def test_encodable_text_is_unchanged(self):
        status, _, body = self.answer(b'{"status_code":"caf\\u00e9 ok"}')
        self.assertEqual(status, "200 OK")
        self.assertIn(b"caf\xc3\xa9 ok", body)  # U+00E9 as UTF-8


if __name__ == "__main__":
    unittest.main()
