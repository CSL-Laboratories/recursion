"""RT6-A: the sign-in check reads the authority as the URL library does, and a backslash there is not shown.

A-10: ``holds_sign_in`` found the authority before it left out what the URL library strips from the front (the C0
controls and space) or deletes anywhere (tab, CR, LF), so seven forms the library reads as ``user:secret@`` were
not a sign-in to it. A-11: a WHATWG reader (a browser, Node, curl) ends the authority at a backslash, so in
``http://host.com\\@SECRET_TOKEN/`` the library's host is the secret; such an address is now not shown. Every value
here is made up.
"""

from __future__ import annotations

import unittest
from urllib.parse import urlsplit

from recursion_core.shown_address import holds_sign_in, shown_address

S = "SECRETSTANDIN"
BACKSLASH_WORDS = "<an address with a backslash in its authority"
HOST_WORDS = ("<an address with a host that is neither a name of letters, digits, dots, dashes and underscores nor "
              "an IPv6 address in brackets; the address is not shown>")


class SignInReadingTests(unittest.TestCase):
    def test_holds_sign_in_reads_the_authority_as_the_library_does(self) -> None:
        for value in ("http:\t//user:secret@example.com/", "http:\n//user:secret@example.com/",
                      "http:/\r/user:secret@example.com/", "ht\ttp://user:secret@example.com/",
                      "\x01http://user:secret@example.com/", "\x00http://user:secret@example.com/",
                      "/\t/user:secret@example.com/"):
            with self.subTest(value=value):
                self.assertEqual(urlsplit(value).username, "user")
                self.assertTrue(holds_sign_in(value))

    def test_the_published_readings_hold(self) -> None:
        for value in (f"http://u:{S}@127.0.0.1", f"http://u:pa\uff03{S}@127.0.0.1/v1", f"//u:{S}@h:22",
                      f"ftp://{S}@h", f"http://:{S}@h", "http://u:@h", f"http://u:{S}\n@h", f"http://u:{S}@/v1"):
            with self.subTest(value=value):
                self.assertTrue(holds_sign_in(value))
        for value in ("http://127.0.0.1:8645/v1", "", None, 22, b"u:p@h", "http://h/a%40b", f"http://127.0.0.1/a@{S}",
                      f"http://h/v1?x=a@{S}", f"http://h/v1#a@{S}", "http://@h", "http://:@h", "http://\t@h",
                      f"user:{S}@h:22", "@", f"http://user:pa?{S}@h/v1"):
            with self.subTest(value=value):
                self.assertFalse(holds_sign_in(value))


class BackslashTests(unittest.TestCase):
    def test_a_backslash_before_an_at_is_not_shown(self) -> None:
        for value, schemes in (("http://host.com\\@SECRET_TOKEN/", ("http", "https")),
                               ("http://host.com\\@SECRET_TOKEN/", None),
                               ("http://u:p\\x@h/", ("http", "https"))):
            with self.subTest(value=value, schemes=schemes):
                shown = shown_address(value, schemes=schemes, plain_path=True)
                self.assertNotIn("SECRET_TOKEN", shown)
                self.assertTrue(shown.startswith(BACKSLASH_WORDS), shown)
                self.assertNotIn("@", shown)

    def test_backslash_forms_refused_before_keep_their_words(self) -> None:
        for value in ("//server\\share/x", "http://u:p@h\\x/"):
            with self.subTest(value=value):
                self.assertEqual(shown_address(value), HOST_WORDS)


if __name__ == "__main__":
    unittest.main()
