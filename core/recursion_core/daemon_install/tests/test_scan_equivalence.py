import unittest

from recursion_core.daemon_install import mountinfo, unit


class ScanEquivalence(unittest.TestCase):
    def test_mount_boundaries(self):
        first = b"1 2 8:1 / /a\r\xc2\xa0b rw shared:7 - ext4\r\n"
        last = b"3 2 8:2 / /c rw - tmpfs"
        raw = first + b"\nno fields\n" + last
        for data in (raw, bytearray(raw)):
            a, b = mountinfo.mount_lines(data)
            self.assertEqual(a.mount_point, b"/a\r\xc2\xa0b")
            self.assertEqual((a.fstype, b.fstype), (b"ext4\r", b"tmpfs"))
            self.assertIs(type(a.fstype), type(data))

    def test_systemd_blanks(self):
        for n in range(128):
            c = chr(n)
            if c not in ("'", '"', "\\"):
                expected = ["a", "b"] if c in " \t\r\n" else ["a" + c + "b"]
                self.assertEqual(unit._words("a" + c + "b"), expected)
        self.assertEqual(unit._words('a "" b\\sc \u2003'), ["a", "", "b c", "\u2003"])
        self.assertIsNone(unit._words("a 'b"))

    def test_environment_text(self):
        self.assertEqual(unit._systemd_escaped("a b/\u2603"), "a b/\u2603")
        self.assertEqual(unit._systemd_escaped('%\t"\\\x7f'), r'%%\x09\"\\\x7f')
