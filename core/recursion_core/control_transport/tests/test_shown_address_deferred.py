"""The Unix transport imports shown_address only to put a refused address into words (CSL-238).

A socket path that ``refuse_remote_bind`` takes never needs ``shown_address`` (nor ``urllib.parse`` behind it), so
``control_transport/unix.py`` imports it the first time a refusal, or a reader of the module's attribute, asks for
it. These tests hold the refusals' words to what they were, the attribute to the same function, a stand-in set on
the module to being the one the refusals use, and, in a fresh interpreter, what an accepted path leaves out.
"""
from __future__ import annotations

import json
import os
import pathlib
import subprocess
import sys
import unittest
from unittest import mock

CORE = pathlib.Path(__file__).resolve().parents[3]


def fresh(code: str) -> dict:
    script = "import json, sys\nsys.path.insert(0, %r)\n%s\n" % (str(CORE), code)
    done = subprocess.run([sys.executable, "-S", "-B", "-c", script], capture_output=True, text=True, cwd=str(CORE),
                          timeout=120)
    if done.returncode != 0:
        raise AssertionError(done.stderr)
    return json.loads(done.stdout.strip().splitlines()[-1])


class ShownAddressDeferredTests(unittest.TestCase):
    def test_an_accepted_path_imports_neither_shown_address_nor_urllib(self):
        # Absolute on this platform: on Windows a path from the root with no drive is not absolute from 3.13 on.
        sample = os.path.abspath("/run/user/1000/recursion/control.sock")
        got = fresh("from recursion_core.control_transport import unix\n"
                    "path = unix.refuse_remote_bind(%r)\n"
                    "print(json.dumps({'path': path, 'shown': 'recursion_core.shown_address' in sys.modules,\n"
                    "                  'urllib': 'urllib.parse' in sys.modules,\n"
                    "                  'attr': 'shown_address' in vars(unix)}))" % (sample,))
        self.assertEqual(got["path"], sample)
        self.assertEqual(got, {"path": sample, "shown": False, "urllib": False, "attr": False})

    def test_a_refusal_imports_it_and_words_the_address_as_before(self):
        got = fresh(
            "from recursion_core.control_transport import unix\n"
            "words = []\n"
            "for address in ('https://user:secret@example.com:8443/x?q=1#f', 'example.com:22', 'fe80::1%eth0',\n"
            "                '127.0.0.1:9', 'unix://host:80'):\n"
            "    try:\n"
            "        unix.refuse_remote_bind(address)\n"
            "    except unix.RemoteBindRefused as exc:\n"
            "        words.append(str(exc))\n"
            "from recursion_core.shown_address import shown_address\n"
            "print(json.dumps({'words': words, 'same': unix.shown_address is shown_address,\n"
            "                  'urllib': 'urllib.parse' in sys.modules}))")
        self.assertTrue(got["same"])
        self.assertTrue(got["urllib"])
        self.assertEqual(len(got["words"]), 5)
        for text in got["words"]:
            self.assertTrue(text.startswith("remote_bind_refused: "), text)
            self.assertIn("is a network address", text)
            self.assertNotIn("secret", text)
            self.assertNotIn("eth0", text)

    def test_the_words_equal_those_of_shown_address_called_directly(self):
        from recursion_core.control_transport import unix
        from recursion_core.shown_address import shown_address

        for address, shown_from in (("https://a:b@example.com/p", "https://a:b@example.com/p"),
                                    ("example.com:22", "//example.com:22"), ("fe80::1", "//[fe80::1]")):
            with self.subTest(address=address):
                with self.assertRaises(unix.RemoteBindRefused) as caught:
                    unix.refuse_remote_bind(address)
                self.assertEqual(str(caught.exception), unix._network_address(shown_address(shown_from)))

    def test_a_stand_in_set_on_the_module_is_the_one_a_refusal_uses(self):
        from recursion_core.control_transport import unix

        with mock.patch.object(unix, "shown_address", return_value="SHOWN") as stand_in:
            with self.assertRaises(unix.RemoteBindRefused) as caught:
                unix.refuse_remote_bind("example.com:22")
        stand_in.assert_called_once_with("//example.com:22")
        self.assertIn("remote_bind_refused: SHOWN is a network address", str(caught.exception))
        from recursion_core.shown_address import shown_address
        self.assertIs(unix.shown_address, shown_address)

    def test_another_missing_name_is_still_an_attribute_error(self):
        from recursion_core.control_transport import unix

        with self.assertRaises(AttributeError):
            unix.no_such_name  # noqa: B018
        with self.assertRaises(ImportError):
            exec("from recursion_core.control_transport.unix import no_such_name", {})


if __name__ == "__main__":
    unittest.main()
